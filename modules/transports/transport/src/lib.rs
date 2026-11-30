//! The `transport` module: the point transport kinds register under and the transport over QUIC.
//!
//! The contract a protocol and a transport meet on is `ours-transport-api`; the HTTP/2 tunnel the
//! HTTP-based kinds share is `ours_proto::h2`.

#[cfg(feature = "quic")]
mod quic;

use ours_api::{Module, Provide};

pub const MODULE: Module = Module {
    name: "transport",
    requires: &["dial", "tls"],
    provides: &[
        Provide::Point("transport"),
        Provide::Schema {
            name: "transport",
            schema,
        },
        Provide::Extension {
            point: "transport",
            key: "quic",
            value: &quic::QUIC,
        },
    ],
};

/// A build without QUIC refuses a transport over it.
#[cfg(not(feature = "quic"))]
mod quic {
    use std::sync::Arc;

    use ours_config::options::ListenOptions;
    use ours_tls_options::{InboundTLSOptions, OutboundTLSOptions};
    use ours_transport_api::{Quic, QuicDial, QuicDialer, QuicListener, ServerTransport};

    const UNAVAILABLE: &str = "a transport over QUIC needs the transport feature `quic`";

    pub(crate) const QUIC: Quic<ListenOptions> = Quic {
        dial: dialer,
        listen: listener,
    };

    fn dialer(_: &ours_api::Services) -> QuicDialer {
        Arc::new(dial)
    }

    fn dial(
        _: Arc<dyn ours_api::dial::Dialer>,
        _: ours_api::Metadata,
        _: &OutboundTLSOptions,
        _: &str,
        _: &[&str],
    ) -> Result<QuicDial, String> {
        Err(UNAVAILABLE.into())
    }

    fn listener(
        _: &ListenOptions,
        _: Arc<dyn ServerTransport>,
        _: &ours_api::Services,
        _: Option<&InboundTLSOptions>,
    ) -> Result<Box<dyn QuicListener>, String> {
        Err(UNAVAILABLE.into())
    }
}

fn schema(decoders: &ours_api::config::Decoders) -> ours_json::Value {
    use ours_config::schema::{object, reference};

    let kinds: Vec<_> = decoders
        .schema_names()
        .filter_map(|name| Some((name.strip_prefix("transport.")?, reference(name))))
        .collect();
    object(&kinds)
}

#[cfg(test)]
mod tests {
    use ours_config::options::ListenOptions;
    use ours_transport_api::Quic;

    #[test]
    fn quic_is_found_at_the_point_by_the_listen_options() {
        let extensions = ours_api::Extensions::new(&[&super::MODULE]);
        assert!(
            extensions
                .get::<Quic<ListenOptions>>("transport", "quic")
                .is_some()
        );
    }
}
