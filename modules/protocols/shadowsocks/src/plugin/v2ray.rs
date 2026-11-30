//! `v2ray-plugin` as sing-box builds it in (`sip003/v2ray.go`): WebSocket, with TLS when asked,
//! and the connection carried as one mux.cool session unless `mux=0`. The QUIC mode is not
//! carried.
//!
//! The WebSocket is the `ws` variant of the `transport` block, built from a block the plugin's
//! options make; the configuration keeps the options as written.

use std::io;
use std::sync::Arc;

use ours_api::config::{BlockDecoder, Blocks};
use ours_api::dial::Dialer;
use ours_api::tls::TlsClient;
use ours_api::{BoxFuture, Context, Destination, Metadata, Stream};
use ours_codec::types::Listable;
use ours_json::{Member, Node, Value};
use ours_tls_options::OutboundTLSOptions;
use ours_transport_api::variant::{self, BLOCK};
use ours_transport_api::{Caps, ClientTransport, Request, Setup};

use super::Args;

pub(super) struct V2Ray {
    server: Destination,
    tls: Option<Arc<dyn TlsClient>>,
    websocket: Arc<dyn ClientTransport>,
    mux: bool,
}

/// The WebSocket client the `ws` transport of this build makes of the plugin's path and host.
fn websocket(
    cx: &Context<'_>,
    path: &str,
    host: &str,
    setup: &Setup,
) -> Result<Arc<dyn ClientTransport>, String> {
    let decode = cx
        .services
        .get::<ours_api::Extensions>()
        .and_then(|extensions| extensions.get::<BlockDecoder>(BLOCK, "ws"))
        .ok_or("v2ray-plugin: the ws transport is not built in")?;
    let node = Node::new(Value::Object(vec![
        Member::new("path", Value::String(path.to_string())),
        Member::new(
            "headers",
            Value::Object(vec![Member::new("Host", Value::String(host.to_string()))]),
        ),
    ]));
    let mut blocks = Blocks::default();
    blocks.insert(
        BLOCK,
        decode(&node).map_err(|error| format!("v2ray-plugin: {}", error.message))?,
    );
    variant::client(&blocks, setup, Caps::STREAM)?
        .ok_or_else(|| "v2ray-plugin: the ws transport built nothing".to_string())
}

impl V2Ray {
    pub(super) fn new(
        options: &Args,
        server: &Destination,
        cx: &Context<'_>,
    ) -> Result<V2Ray, String> {
        let mut tls_options = OutboundTLSOptions {
            enabled: options.get("tls").is_some(),
            ..Default::default()
        };
        if let Some(path) = options.get("cert") {
            tls_options.certificate_path = path.to_string();
        }
        if let Some(raw) = options.get("certRaw") {
            tls_options.certificate = Listable(vec![format!(
                "-----BEGIN CERTIFICATE-----\n{raw}\n-----END CERTIFICATE-----"
            )]);
        }
        let host = match options.get("host") {
            Some(host) => {
                tls_options.server_name = host.to_string();
                host
            }
            None => "cloudfront.com",
        };
        let mux = match options.get("mode").unwrap_or("websocket") {
            "websocket" => match options.get("mux") {
                Some(value) => {
                    value
                        .parse::<i64>()
                        .map_err(|error| format!("parse mux value: {error}"))?
                        > 0
                }
                None => true,
            },
            "quic" => return Err("v2ray-plugin: quic mode is not supported".to_string()),
            mode => return Err(format!("v2ray-plugin: unknown mode: {mode}")),
        };
        let setup = Setup {
            tls: tls_options.enabled,
            server_name: tls_options.server_name.clone(),
            ..Default::default()
        };
        let websocket = websocket(cx, options.get("path").unwrap_or("/"), host, &setup)?;
        let tls = if tls_options.enabled {
            tls_options.alpn = Listable(
                websocket
                    .alpn()
                    .iter()
                    .map(|alpn| alpn.to_string())
                    .collect(),
            );
            let address = match server {
                Destination::Socket(address) => address.ip().to_string(),
                Destination::Domain(name, _) => name.to_string(),
            };
            Some(ours_tls_options::Tls::of(cx.services)?.client(&tls_options, &address)?)
        } else {
            None
        };
        Ok(V2Ray {
            server: server.clone(),
            tls,
            websocket,
            mux,
        })
    }
}

impl super::Plugin for V2Ray {
    fn connect<'a>(
        &'a self,
        dialer: &'a dyn Dialer,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async move {
            let mut stream = dialer.stream(metadata).await?;
            if let Some(tls) = &self.tls {
                stream = tls.connect(stream).await?;
            }
            let stream = self
                .websocket
                .connect(stream, Request::new(self.server.clone()))
                .await?
                .stream;
            if !self.mux {
                return Ok(stream);
            }
            let destination = Destination::Domain(super::cool::DESTINATION.into(), 666);
            Ok(Stream::Boxed(Box::new(super::cool::Single::new(
                stream,
                destination,
            ))))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn built(options: &str) -> Result<V2Ray, String> {
        let dns = Arc::new(ours_api::DnsCell::new());
        let certificates = ours_mod_tls::Certificates::new(None).unwrap();
        let mut services = ours_api::Services::of(Arc::clone(&certificates));
        ours_tls_options::Tls::new(certificates).publish(&mut services);
        services.insert(Arc::new(ours_api::Extensions::new(&[
            &ours_mod_transport_ws::MODULE,
        ])));
        let cx = Context {
            default_mark: 0,
            dns: &dns,
            services: &services,
            host: None,
        };
        V2Ray::new(
            &Args::parse(options).unwrap(),
            &Destination::Domain("ss.example".into(), 443),
            &cx,
        )
    }

    #[test]
    fn options_follow_sing_box() {
        let plugin = built("").unwrap();
        assert!(plugin.mux && plugin.tls.is_none());
        assert!(!built("mux=0").unwrap().mux);
        assert!(
            built("tls;host=cdn.example;path=/ws")
                .unwrap()
                .tls
                .is_some()
        );
        assert_eq!(
            built("mode=quic").err().unwrap(),
            "v2ray-plugin: quic mode is not supported"
        );
        assert_eq!(
            built("mode=grpc").err().unwrap(),
            "v2ray-plugin: unknown mode: grpc"
        );
        assert!(built("mux=x").err().unwrap().starts_with("parse mux value"));
    }

    /// The upgrade request the plugin's WebSocket sends, its random key left out.
    async fn first_request(options: &str) -> String {
        use tokio::io::AsyncReadExt;
        let plugin = built(options).unwrap();
        let (client, mut server) = tokio::io::duplex(4096);
        let request = Request::new(Destination::Domain("ss.example".into(), 443));
        let connect = plugin
            .websocket
            .connect(Stream::Boxed(Box::new(client)), request);
        let read = async move {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut chunk = [0u8; 1];
                if server.read(&mut chunk).await.unwrap() == 0 {
                    break;
                }
                request.push(chunk[0]);
            }
            request
        };
        let (_, request) = tokio::join!(connect, read);
        String::from_utf8(request)
            .unwrap()
            .split("\r\n")
            .map(|line| match line.split_once(": ") {
                Some((name, _)) if name.eq_ignore_ascii_case("Sec-WebSocket-Key") => {
                    format!("{name}: -")
                }
                _ => line.to_string(),
            })
            .collect::<Vec<_>>()
            .join("\r\n")
    }

    #[tokio::test]
    async fn the_websocket_request_follows_the_options() {
        assert_eq!(
            first_request("mode=websocket;tls;host=cdn.example;path=/ws;mux=1").await,
            "GET /ws HTTP/1.1\r\nHost: cdn.example\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: -\r\n\
             User-Agent: Go-http-client/1.1\r\n\r\n"
        );
        assert_eq!(
            first_request("").await,
            "GET / HTTP/1.1\r\nHost: cloudfront.com\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: -\r\n\
             User-Agent: Go-http-client/1.1\r\n\r\n"
        );
        assert_eq!(
            first_request("host=a.example;path=ws?ed=2048;mux=0").await,
            "GET /ws%3Fed=2048 HTTP/1.1\r\nHost: a.example\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: -\r\n\
             User-Agent: Go-http-client/1.1\r\n\r\n"
        );
    }
}
