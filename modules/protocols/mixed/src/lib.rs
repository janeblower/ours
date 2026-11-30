//! The `mixed` inbound: the HTTP inbound and SOCKS on one port, told apart by the first byte of a
//! connection (`protocol/mixed` in sing-box 1.14.4).

use std::io;
use std::sync::Arc;
use std::time::Duration;

use ours_api::tls::TlsServer;
use ours_api::{BoxFuture, Dispatch, Inbound, Metadata, Services, Stream};
use ours_codec::types::User;
use ours_proto::http::options::HTTPMixedInboundOptions;
use ours_proto::socks::Accepted;

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "mixed",
    requires: &["dial", "tls"],
    provides: &[
        ours_api::Provide::Blocks {
            section: "inbounds",
            key: "mixed",
            blocks: &["tls"],
        },
        ours_api::Provide::Schema {
            name: "inbounds.mixed",
            schema: |_| {
                ours_config::schema::without(
                    ours_config::schema::inbound::<HTTPMixedInboundOptions>(),
                    &["domain_resolver", "set_system_proxy"],
                )
            },
        },
        ours_api::Provide::Inbound {
            key: "mixed",
            decode: ours_config::listener_with_unique_users::<HTTPMixedInboundOptions>,
            build: |tag, blocks, cx| build(tag, blocks.protocol()?, blocks, cx.services),
        },
    ],
};

pub fn build(
    tag: &str,
    options: &HTTPMixedInboundOptions,
    blocks: &ours_api::config::Blocks,
    services: &Services,
) -> Result<Arc<dyn Inbound>, String> {
    let socks = Accepted::new(
        tag,
        &options.users,
        options.listen.socket_options(services)?,
    );
    ours_proto::http::build_mixed(
        tag,
        options,
        || tls(options, blocks, services),
        Some(Arc::new(Socks(Arc::new(socks)))),
        services,
    )
}

/// The TLS server its `tls` block configures, if any, as the `http` inbound has it.
fn tls(
    options: &HTTPMixedInboundOptions,
    blocks: &ours_api::config::Blocks,
    services: &Services,
) -> Result<Option<Arc<dyn TlsServer>>, String> {
    match ours_tls_options::block::inbound(blocks, &options.tls)? {
        Some(tls) => Ok(Some(
            ours_tls_options::Tls::of(services)?.server(&ours_proto::http::enabled(tls))?,
        )),
        None => Ok(None),
    }
}

/// The SOCKS side: the connections the HTTP side found to start with a SOCKS version.
struct Socks(Arc<Accepted>);

impl ours_proto::http::Socks for Socks {
    fn serve(
        &self,
        stream: Stream,
        read: Vec<u8>,
        metadata: Metadata,
        dispatcher: Arc<dyn Dispatch>,
        udp_timeout: Duration,
    ) -> BoxFuture<'static, io::Result<()>> {
        let accepted = Arc::clone(&self.0);
        Box::pin(async move {
            // SOCKS splices the plain socket it serves, which a connection inside TLS does not have.
            let Stream::Tcp(stream) = stream else {
                return Err(io::Error::other(
                    "SOCKS over TLS on a mixed inbound is not supported",
                ));
            };
            accepted
                .serve(stream, read, metadata.source, dispatcher, udp_timeout)
                .await
        })
    }

    fn users_changed(&self, users: &[User]) {
        self.0.set_users(users);
    }
}
