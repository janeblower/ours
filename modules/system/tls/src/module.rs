//! The certificate store as a module: one store per instance, which a reload moves to another
//! set of roots once the configuration commits.

use std::sync::{Arc, OnceLock};

use ours_api::{Build, Module, Provide, Stage, Unit};
use ours_tls_options::{Tls, TlsFactory};

use crate::roots::{Certificates, Loaded};

pub const MODULE: Module = Module {
    name: "tls",
    requires: &[],
    provides: &[
        Provide::Unit(|| Box::new(Store::default())),
        Provide::Point("tls"),
        Provide::Schema {
            name: "tls",
            schema: crate::schema::schema,
        },
        Provide::Block {
            block: "tls",
            key: "inbound",
            decode: ours_tls_options::block::decode_inbound,
        },
        Provide::Block {
            block: "tls",
            key: "outbound",
            decode: ours_tls_options::block::decode_outbound,
        },
        Provide::Schema {
            name: "certificate",
            schema: |_| {
                ours_config::schema::block(ours_config::schema::fields_of::<
                    crate::CertificateOptions,
                >(&[]))
            },
        },
        Provide::Section {
            key: "certificate",
            kind: Some(ours_api::ComponentKind::Certificate),
            decode: |node, _| ours_api::config::Decoded::of::<crate::CertificateOptions>(node),
        },
    ],
};

#[derive(Default)]
struct Store(OnceLock<Arc<Certificates>>);

struct Prepared {
    store: Arc<Certificates>,
    loaded: Option<Loaded>,
    watch: bool,
}

impl Unit for Store {
    fn build(&self, build: &mut Build<'_>) -> Result<Box<dyn Stage>, String> {
        let options = build.section::<crate::CertificateOptions>("certificate");
        let (store, loaded, watch) = match self.0.get() {
            Some(store) => {
                let loaded = store.prepare(options)?;
                let watch = loaded.is_some();
                (Arc::clone(store), loaded, watch)
            }
            None => {
                let store =
                    Certificates::with_clock(options, ours_config::options::clock(build.services))?;
                (Arc::clone(self.0.get_or_init(|| store)), None, true)
            }
        };
        Tls::new(Arc::clone(&store) as Arc<dyn TlsFactory>).publish(build.services);
        #[cfg(all(feature = "implementation", feature = "quic"))]
        ours_quic::tls::Factory::new(Arc::clone(&store) as Arc<dyn ours_quic::tls::QuicTls>)
            .publish(build.services);
        Ok(Box::new(Prepared {
            store,
            loaded,
            watch,
        }))
    }

    fn close(&self) {
        if let Some(store) = self.0.get() {
            store.stop();
        }
    }
}

impl Stage for Prepared {
    fn commit(self: Box<Self>) {
        if let Some(loaded) = self.loaded {
            self.store.set(loaded);
        }
        if self.watch {
            self.store.watch();
        }
    }
}
