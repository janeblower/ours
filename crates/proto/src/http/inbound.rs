//! The `http` and `mixed` inbounds: one TCP listener each, TCP only, with optional TLS.

use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use crate::http::options::HTTPMixedInboundOptions;
use arc_swap::ArcSwap;
use ours_api::component::{ComponentId, ComponentKind};
use ours_api::dispatch::UDP_TIMEOUT;
use ours_api::shard::Handover;
use ours_api::tls::TlsServer;
use ours_api::{BoxFuture, Dispatch, Inbound, ShardInfo, SocketIdentity, Stream};
use ours_net_sys::SocketOptions;
use ours_runtime::listen::{self, Binding, Tasks};
use tokio::net::TcpListener;
use tracing::info;

use crate::http::auth::Authenticator;
use crate::http::server::{Kind, Server, Socks};

pub struct HttpInbound {
    id: ComponentId,
    tag: Arc<str>,
    kind: Kind,
    listen: SocketAddr,
    socket: SocketOptions,
    identity: Option<SocketIdentity>,
    users: Arc<ArcSwap<Authenticator>>,
    tls: Option<Arc<dyn TlsServer>>,
    socks: Option<Arc<dyn Socks>>,
    udp_timeout: Duration,
    detour: String,
    tasks: Tasks,
}

/// An `http` inbound: HTTP/1.x proxy requests, with optional TLS.
///
/// `tls` makes the TLS server, if the inbound has one; it is called after the other options are
/// checked, so their errors come first.
pub fn build(
    tag: &str,
    options: &HTTPMixedInboundOptions,
    tls: impl FnOnce() -> Result<Option<Arc<dyn TlsServer>>, String>,
    services: &ours_api::Services,
) -> Result<Arc<dyn Inbound>, String> {
    build_with(tag, options, tls, Kind::Http, None, services)
}

/// A `mixed` inbound: SOCKS and HTTP on one port, told apart by the first byte.
///
/// The SOCKS side is another crate's; without one, a SOCKS greeting is logged and the
/// connection closed, rather than being parsed as HTTP.
pub fn build_mixed(
    tag: &str,
    options: &HTTPMixedInboundOptions,
    tls: impl FnOnce() -> Result<Option<Arc<dyn TlsServer>>, String>,
    socks: Option<Arc<dyn Socks>>,
    services: &ours_api::Services,
) -> Result<Arc<dyn Inbound>, String> {
    build_with(tag, options, tls, Kind::Mixed, socks, services)
}

fn build_with(
    tag: &str,
    options: &HTTPMixedInboundOptions,
    tls: impl FnOnce() -> Result<Option<Arc<dyn TlsServer>>, String>,
    kind: Kind,
    socks: Option<Arc<dyn Socks>>,
    services: &ours_api::Services,
) -> Result<Arc<dyn Inbound>, String> {
    let listen = &options.listen;
    if options.set_system_proxy {
        return Err("set_system_proxy: not implemented yet".to_string());
    }
    if options.domain_resolver.is_some() {
        return Err("domain_resolver: not implemented yet".to_string());
    }
    let address = match &listen.listen {
        Some(addr) => addr.0.to_std().ok_or("listen: invalid address")?,
        None => Ipv6Addr::UNSPECIFIED.into(),
    };
    let tls = tls()?;
    let udp_timeout = u64::try_from(listen.udp_timeout.0.as_nanos())
        .ok()
        .filter(|&nanos| nanos > 0);
    Ok(Arc::new(HttpInbound {
        id: ComponentId::new(ComponentKind::Inbound, tag),
        tag: tag.into(),
        kind,
        listen: SocketAddr::new(address, listen.listen_port),
        socket: listen.socket_options(services)?,
        identity: listen.socket_identity(),
        users: Arc::new(ArcSwap::from_pointee(Authenticator::new(&options.users))),
        tls,
        socks,
        udp_timeout: udp_timeout.map_or(UDP_TIMEOUT, Duration::from_nanos),
        detour: listen.detour.clone(),
        tasks: Tasks::default(),
    }))
}

/// The inbound TLS options as TLS actually in use: `enabled` is not what the reference reads.
///
/// As the reference: a `tls` object configures TLS whether or not it says `enabled`, which the
/// reference never reads here (`common/tls.NewServerWithOptions`).
pub fn enabled(tls: &ours_tls_options::InboundTLSOptions) -> ours_tls_options::InboundTLSOptions {
    let mut tls = tls.clone();
    tls.enabled = true;
    tls
}

impl HttpInbound {
    fn warn_if_open(&self, requires_auth: bool) {
        if !requires_auth && !self.listen.ip().is_loopback() {
            tracing::warn!(
                "inbound/{}[{}]: proxy listens on {} without authentication",
                self.kind.type_name(),
                self.tag,
                self.listen
            );
        }
    }
}

impl Inbound for HttpInbound {
    fn socket_identity(&self) -> Option<SocketIdentity> {
        self.identity.clone()
    }

    fn start(
        &self,
        dispatcher: Arc<dyn Dispatch>,
        shard: &ShardInfo,
        sockets: &Handover,
    ) -> io::Result<()> {
        let mut binding = Binding::new(&self.id, self.listen, &self.socket, shard, sockets);
        let listener = binding.tcp()?;
        if shard.index == 0 {
            info!(
                "inbound/{}[{}]: tcp server started at {}",
                self.kind.type_name(),
                self.tag,
                listener.local_addr()?
            );
            self.warn_if_open(self.users.load().required());
            if let Some(tls) = &self.tls {
                Arc::clone(tls).watch();
            }
        }
        let server = Arc::new(Server {
            kind: self.kind,
            tag: Arc::clone(&self.tag),
            authenticator: Arc::clone(&self.users),
            udp_timeout: self.udp_timeout,
            socks: self.socks.clone(),
            tls: self.tls.clone(),
        });
        binding.keep();
        self.tasks.spawn(accept(
            listener,
            server,
            ours_api::detour::detour(dispatcher, &self.detour),
            self.socket.clone(),
        ));
        Ok(())
    }

    /// Users are left out of the fingerprint, so a reload that only changes them lands here:
    /// connections opened after it authenticate against the new list, and the running ones keep
    /// the answer they already got.
    fn hot_changed(&self, blocks: &ours_api::config::Blocks) {
        let Ok(options) = blocks.protocol::<HTTPMixedInboundOptions>() else {
            return;
        };
        let users = &options.users;
        if self.users.load().required() && users.is_empty() {
            self.warn_if_open(false);
        }
        self.users.store(Arc::new(Authenticator::new(users)));
        if let Some(socks) = &self.socks {
            socks.users_changed(users);
        }
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        if let Some(tls) = &self.tls {
            tls.stop();
        }
        self.tasks.close()
    }
}

async fn accept(
    listener: TcpListener,
    server: Arc<Server>,
    dispatcher: Arc<dyn Dispatch>,
    options: SocketOptions,
) {
    let type_name = server.kind.type_name();
    let name = Arc::from(format!("inbound/{type_name}[{}]", server.tag));
    listen::accept(listener, name, options, move |tcp, source| {
        let server = Arc::clone(&server);
        let dispatcher = Arc::clone(&dispatcher);
        async move {
            let stream = match &server.tls {
                Some(tls) => match listen::handshake(tls.accept_tcp(tcp, true)).await {
                    Ok(accepted) => accepted.stream,
                    Err(error) => {
                        listen::refused(
                            &format!("inbound/{type_name}[{}]", server.tag),
                            source,
                            &error,
                        );
                        return;
                    }
                },
                None => Stream::Tcp(tcp),
            };
            server.serve(stream, source, dispatcher).await;
        }
    })
    .await
}
